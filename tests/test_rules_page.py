"""规则页面测试：B 字段（kind/origin/group）、筛选、启停联动、校验、导入与错误。"""
from __future__ import annotations

from ui.mocks import MockRuleService
from ui.rules_page import RulesPage


def make_page(qtbot, rules=None):
    rules = rules or MockRuleService()
    page = RulesPage(rules)
    qtbot.addWidget(page)
    page.on_activated()
    return page, rules


def rule_ids_in_table(page) -> list[str]:
    return [
        page.rules_table.item(row, 1).text()
        for row in range(page.rules_table.rowCount())
    ]


def find_rule_row(page, rule_id: str) -> int:
    ids = rule_ids_in_table(page)
    return ids.index(rule_id) if rule_id in ids else -1


def test_initial_table_and_tiles(qtbot):
    page, rules = make_page(qtbot)
    assert page.rules_table.rowCount() == 11  # 10 条 YARA + 1 条 Sigma 示例
    assert "显示 11 / 共 11 条" in page.count_label.text()
    assert page.total_tile.value_label.text() == "11"
    assert page.enabled_tile.value_label.text() == "7"
    assert page.version_tile.value_label.text() == "v2026.12.1"
    assert page.error_tile.value_label.text() == "1"
    # 列：启用、规则 ID、名称、类型、分类、来源、规则包版本、编译错误
    assert page.rules_table.horizontalHeaderItem(1).text() == "规则 ID"
    assert page.rules_table.horizontalHeaderItem(3).text() == "类型"
    row = find_rule_row(page, "public_ransom_note")
    assert row >= 0
    assert page.toggle_button_for_row(row).isChecked()
    assert page.rules_table.item(row, 3).text() == "YARA"
    assert page.rules_table.item(row, 4).text() == "勒索行为"
    assert page.rules_table.item(row, 5).text() == "公开规则库（演示）"
    assert page.rules_table.item(row, 6).text() == "v2026.12.1"
    assert page.rules_table.item(row, 7).text() == "无"
    broken_row = find_rule_row(page, "course_draft_broken_rule")
    assert "2 个错误" in page.rules_table.item(broken_row, 7).text()
    sigma_row = find_rule_row(page, "sigma_suspicious_powershell")
    assert sigma_row >= 0
    assert page.rules_table.item(sigma_row, 3).text() == "Sigma"
    assert page.rules_table.item(sigma_row, 4).text() == "日志场景"
    assert page.rules_table.item(sigma_row, 6).text() == "—"


def test_filters_search_kind_origin_category_source_state(qtbot):
    page, rules = make_page(qtbot)
    page.search_edit.setText("lab11")
    assert page.rules_table.rowCount() == 2
    assert set(rule_ids_in_table(page)) == {"course_lab11_msgina", "course_lab11_injector"}
    page.search_edit.setText("")
    assert page.rules_table.rowCount() == 11

    page.kind_filter.setCurrentIndex(page.kind_filter.findData("sigma"))
    assert rule_ids_in_table(page) == ["sigma_suspicious_powershell"]
    page.kind_filter.setCurrentIndex(page.kind_filter.findData("yara"))
    assert page.rules_table.rowCount() == 10
    page.kind_filter.setCurrentIndex(0)

    page.category_filter.setCurrentIndex(page.category_filter.findData("课程样本"))
    assert page.rules_table.rowCount() == 4
    page.state_filter.setCurrentIndex(page.state_filter.findData(True))
    assert page.rules_table.rowCount() == 3
    assert "course_lab03_dll_export" not in rule_ids_in_table(page)
    page.state_filter.setCurrentIndex(0)
    page.category_filter.setCurrentIndex(0)

    page.origin_filter.setCurrentIndex(page.origin_filter.findData("public"))
    assert page.rules_table.rowCount() == 5
    page.origin_filter.setCurrentIndex(page.origin_filter.findData("custom"))
    assert page.rules_table.rowCount() == 5
    page.origin_filter.setCurrentIndex(page.origin_filter.findData("sigma"))
    assert page.rules_table.rowCount() == 1
    page.origin_filter.setCurrentIndex(0)

    page.source_filter.setCurrentIndex(page.source_filter.findData("公开规则库（演示）"))
    assert page.rules_table.rowCount() == 5
    page.source_filter.setCurrentIndex(0)
    page.state_filter.setCurrentIndex(page.state_filter.findData(True))
    assert page.rules_table.rowCount() == 7
    page.state_filter.setCurrentIndex(0)
    assert page.rules_table.rowCount() == 11


def test_toggle_enabled_from_checkbox_reloads_and_bumps_version(qtbot):
    page, rules = make_page(qtbot)
    row = find_rule_row(page, "public_ransom_note")
    toggle = page.toggle_button_for_row(row)
    assert toggle.isChecked()
    toggle.click()  # 单条规则：无需联动确认

    assert next(r for r in rules.list_rules() if r.rule_id == "public_ransom_note").enabled is False
    assert rules.get_package_info().version == "v2026.12.2"
    assert page.version_tile.value_label.text() == "v2026.12.2"
    assert page.enabled_tile.value_label.text() == "6"
    assert not page.feedback_banner.isHidden()
    assert "已停用规则 public_ransom_note" in page.feedback_banner.text
    row_after = find_rule_row(page, "public_ransom_note")
    assert not page.toggle_button_for_row(row_after).isChecked()

    page.toggle_rule("public_ransom_note", True)
    assert rules.get_package_info().version == "v2026.12.3"
    assert page.enabled_tile.value_label.text() == "7"


def test_group_toggle_preview_cancel_and_confirm(qtbot):
    page, rules = make_page(qtbot)
    seen: list[tuple[tuple[str, ...], bool]] = []
    page._confirm_affected = lambda affected, enabled: (seen.append((tuple(affected), enabled)) or False)

    row = find_rule_row(page, "course_lab11_msgina")
    page.toggle_button_for_row(row).click()  # 该组包含 msgina + injector
    assert seen and set(seen[-1][0]) == {"course_lab11_msgina", "course_lab11_injector"}
    assert all(r.enabled for r in rules.list_rules() if r.rule_id.startswith("course_lab11_"))
    assert "已取消" in page.feedback_banner.text

    page._confirm_affected = lambda affected, enabled: (seen.append((tuple(affected), enabled)) or True)
    row = find_rule_row(page, "course_lab11_msgina")
    page.toggle_button_for_row(row).click()
    assert all(
        not r.enabled for r in rules.list_rules() if r.rule_id.startswith("course_lab11_")
    )
    assert page.enabled_tile.value_label.text() == "5"
    assert "联动 2 条规则" in page.feedback_banner.text


def test_toggle_invalid_rule_fails_and_reverts(qtbot):
    page, rules = make_page(qtbot)
    result = page.toggle_rule("course_draft_broken_rule", True)
    assert result is False
    assert next(r for r in rules.list_rules() if r.rule_id == "course_draft_broken_rule").enabled is False
    assert not page.feedback_banner.isHidden()
    assert "失败" in page.feedback_banner.text
    assert "不能启用" in page.feedback_banner.text
    row = find_rule_row(page, "course_draft_broken_rule")
    assert not page.toggle_button_for_row(row).isChecked()


def test_rule_detail_contains_b_fields(qtbot):
    page, rules = make_page(qtbot)
    row = find_rule_row(page, "course_draft_broken_rule")
    page.rules_table.selectRow(row)
    assert page.detail_stack.currentWidget() is page.detail_page
    assert page.detail_labels["rule_id"].text() == "course_draft_broken_rule"
    assert page.detail_labels["kind"].text() == "YARA"
    assert page.detail_labels["origin"].text() == "课程自编"
    assert page.detail_labels["enabled"].text() == "未启用"
    assert "语法错误" in page.detail_labels["compile_errors"].text()
    assert "未定义的字符串标识符" in page.detail_labels["compile_errors"].text()

    sigma_row = find_rule_row(page, "sigma_suspicious_powershell")
    page.rules_table.selectRow(sigma_row)
    assert page.detail_labels["kind"].text() == "Sigma"
    assert page.detail_labels["origin"].text() == "Sigma"


def test_validate_rules_reports_compile_errors(qtbot):
    page, rules = make_page(qtbot)
    errors = page.validate_rules()
    assert errors is not None and len(errors) == 2
    assert not page.feedback_banner.isHidden()
    assert "发现 2 个编译错误" in page.feedback_banner.text
    assert "语法错误" in page.feedback_banner.text


def test_import_added_duplicate_and_compile_error(qtbot, tmp_path):
    page, rules = make_page(qtbot)
    good = tmp_path / "demo_import.yar"
    good.write_text(
        'rule ui_demo_imported {\n strings: $a = "demo"\n condition: $a\n}\n', encoding="utf-8"
    )
    result = page.import_rule_file(str(good))
    assert result is not None
    assert result.added_rule_ids == ("ui_demo_imported",)
    assert not result.duplicate_rule_ids
    assert not result.compile_errors
    assert not page.import_banner.isHidden()
    assert "新增 1 条" in page.import_banner.text
    assert page.last_import_result is result
    assert "ui_demo_imported" in rule_ids_in_table(page)
    new_row = find_rule_row(page, "ui_demo_imported")
    assert not page.toggle_button_for_row(new_row).isChecked()
    assert page.rules_table.item(new_row, 3).text() == "YARA"
    assert page.total_tile.value_label.text() == "12"

    # 重复导入只提示重复，不再新增
    result2 = page.import_rule_file(str(good))
    assert result2.added_rule_ids == ()
    assert result2.duplicate_rule_ids == ("ui_demo_imported",)
    assert "重复 1 条" in page.import_banner.text
    assert page.total_tile.value_label.text() == "12"

    # 编译错误文件：提示错误信息
    bad = tmp_path / "broken.yar"
    bad.write_text("rule ui_demo_broken {\n SYNTAX_ERROR\n}\n", encoding="utf-8")
    result3 = page.import_rule_file(str(bad))
    assert result3 is not None
    assert len(result3.compile_errors) == 1
    assert result3.compile_errors[0].rule_id == "ui_demo_broken"
    assert not page.import_banner.isHidden()
    assert "编译错误 1 个" in page.import_banner.text
    assert "规则语法错误" in page.import_banner.text

    # 文件不存在时给出错误提示，不崩溃
    result4 = page.import_rule_file(str(tmp_path / "missing.yar"))
    assert result4 is None
    assert not page.import_banner.isHidden()
    assert "导入规则失败" in page.import_banner.text


def test_import_sigma_yaml_shows_kind(qtbot, tmp_path):
    page, rules = make_page(qtbot)
    yml = tmp_path / "demo_sigma.yml"
    yml.write_text("title: Demo Sigma Rule\nid: demo_sigma_001\ndetection:\n  sel: x\n", encoding="utf-8")
    result = page.import_rule_file(str(yml))
    assert result is not None and len(result.added_rule_ids) == 1
    rid = result.added_rule_ids[0]
    row = find_rule_row(page, rid)
    assert row >= 0
    assert page.rules_table.item(row, 3).text() == "Sigma"
    assert page.rules_table.item(row, 6).text() == "—"


def test_refresh_reloads_changes_made_outside(qtbot):
    page, rules = make_page(qtbot)
    rules.set_rule_enabled("public_persistence_runkey", True)
    page.refresh_button.click()
    assert page.enabled_tile.value_label.text() == "8"
    assert page.version_tile.value_label.text() == rules.get_package_info().version
