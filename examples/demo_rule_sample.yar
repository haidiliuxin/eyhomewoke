rule ui_demo_imported {
    meta:
        author = "C 界面演示"
        description = "仅用于演示规则导入的示例文本，不参与真实扫描"
    strings:
        $marker = "DEMO_IMPORT_MARKER"
    condition:
        $marker
}
