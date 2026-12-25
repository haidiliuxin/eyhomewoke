// 语法错误示例：仅用于演示规则导入时的编译错误提示（Mock 演示用，不是真实 YARA 校验）
rule ui_demo_broken {
    strings:
        $a = "未闭合的字符串
    condition:
        $a
}
