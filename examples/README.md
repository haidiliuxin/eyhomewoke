# 规则导入演示文件

这里的两个 `.yar` 文件都是**无害的示例文本**，仅用于演示 C 的规则导入界面：

- `demo_rule_sample.yar`：Mock 规则服务可以解析出一个新规则 `ui_demo_imported`（默认未启用）。
- `demo_rule_broken.yar`：Mock 规则服务会返回编译错误，用于演示导入错误提示。

Mock 的导入解析只做简单的 rule 名称匹配，**不是真正的 YARA 编译器**；真实规则校验由 B 的规则管理模块完成。
