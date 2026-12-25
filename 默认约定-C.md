# C｜默认假设与接口对齐标记

> 2026-12-25 收到 A/B/D 实际接口文档后，早期 16 条“待协商默认约定”大部分已被实际接口确认或替换。
> 差异全文见 [ABD接口对齐-C.md](ABD接口对齐-C.md)；源码中的 `[默认约定 D-xx]` 编号保留，作为历史/位置索引。
> 仍不能从接口文档完全确定的少量实现假设，统一列在本文第 2 节，并在 ABD接口对齐-C.md 第 6 节有更详细说明。

## 1. 原 D-xx 条目与实际接口文档的对照

| 编号 | 原待协商内容 | 实际接口文档/现在的实现 |
|---|---|---|
| D-01 | A 的通知机制 | 实际 A 是 `job.run(target, on_result=..., on_progress=...)`；C 用 `ui/real_backend.py::EngineScanService` 包装成 C 的 `ScanService/ScanListener`，再由 `ScanEventBridge` 转 Qt 信号回主线程。listener 回调可能来自工作线程。 |
| D-02 | 启动/停止返回与异常 | 实际 A：`job.cancel()` 协作取消，未处理项无记录；D `run_and_store` 先落库再通知；摘要 `{run_id, processed, cancelled}`。适配器返回 `job.run_id`；`cancelled`→取消、异常→失败、否则完成；`stop_scan` 只请求取消，最终状态由 worker 的 `on_finished` 给出。 |
| D-03 | “规则配置”传什么 | 实际 B 要求扫描前独立加载**已验证规则包**：`verify_rule_pack()` / `load_verified_pack(expected_version)`。C 保存 `RulePackageInfo.version`；`EngineScanService` 调 `load_verified_pack(expected_version=package_version)` 取 `VerifiedPack.rules` 给 `engine.Scanner`；`enabled_rule_ids=None` 仅保留为 C 侧 `RuleConfig` 字段（实际扫描不允许按稳定 ID 临时筛选，B 文档明确）。无可用包/无启用规则禁用开始。 |
| D-04 | B 导入入参 | 已确认：`import_rules(path: str\|Path)` 单个文件，支持 `.yar/.yara/.yml/.yaml`。C 用文件对话框选单文件，不自己解析/校验规则。 |
| D-05 | 启停后规则包版本刷新 | 已确认：`set_rule_enabled(rule_id, enabled)` 设置同文件整组状态并发布当前配置；C 操作前用 `affected_rule_ids` 预览联动名单并用确认框确认，成功后重新 `list_rules()`、`get_package_info()`；另有 `validate_rules()` 按钮。 |
| D-06 | 统计单位与缺失值 | 已确认：D 的比率为 0.0–1.0，`None` → 界面显示 **“—”**（不再是“未计算”，已统一改 `format_ratio/format_duration` 默认值）；耗时毫秒。C 不重算公式。 |
| D-07 | D 的“图表”是数据还是图片 | 实际 D 无 `get_chart_data`；`evaluation.evaluate` 返回 `groups`（每组 group_name、all、public）。C 用 `groups` 的 accuracy 生成界面分组柱状图（仅 ×100 显示换算）；D 的 `export_report` 另生成 chart.svg 供报告。 |
| D-08 | 导出接口参数 | 实际是 `reporting.export_report(db, run_id, output_dir)`：在所选目录新建子目录，返回 files/summary/groups/chart 四个绝对路径。C 改为一个“导出报告…”按钮 + 目录选择（`getExistingDirectory`），只在批次结束（非 running）后启用；显示生成目录与四个文件名。 |
| D-09 | 分页/筛选语义 | 已确认：`db.list_runs(page, page_size)`、`db.query_results(run_id, verdict, status, rule_id, page, page_size)` 都返回 `{"total", "items"}`，page 从 1 开始，每页 1–1000；省略条件=不限；结果按写入顺序。C 每页选项 20/50/100，判定只筛 命中/未命中；文件状态只筛 ok/error/timeout/cancelled（RUNNING 仅用于批次）。 |
| D-10 | 扫描结束后结果页何时查 D | 实际 D 的 `run_and_store` 先落库再通知界面；适配器在 `run_and_store` 返回后才发 `on_finished`。扫描中结果页用 A 的 on_result 实时缓冲；结束后自动 `query_results` 查 D；若 D 暂不可查则空态+刷新。 |
| D-11 | path / sha256 等字段 | 实际 A/D 用 `run_id, sample_id, name, sha256, status, verdict, rule_ids, error_code, elapsed_ms`。适配器映射：run_id→batch_id、sample_id→file_id、name→path、error_code→error。读取失败 sha256 可为空，界面显示“—”。 |
| D-12 | 规则分类是否可编辑 | 仍为只读：C 只展示/筛选分类、来源、类型、来源类别；不调用 set_rule_category（B 的接口文档也没有此方法）。 |
| D-13 | 接口错误提示 | 仍为页面内 `InlineMessage` 红色/黄色提示，不崩、不弹模态错误框；只有文件选择/保存目录是原生对话框，联动确认是一个 `QMessageBox.question`。 |
| D-14 | start_scan 返回前回调时序 | 适配器 `EngineScanService.start_scan` 先返回 `job.run_id`，再启动后台线程执行 run；A 的进度/结果回调不会早于返回。`ScanPage` 仍按 batch_id 过滤迟到/别的批次事件。 |
| D-15 | UI 如何集成 | 实际接口：`ui.app.create_main_window(...)` / `run_ui(...)`；另新增 `ui.real_backend.build_real_services(db_path, code_version="")` 便于 A 的 main.py 一键构造三个真实服务。窗口初始大小受屏幕可用区域限制。 |
| D-16 | 历史页多选和导出范围 | **已作废**：实际 D 的 evaluate/export_report 都是单 run。历史页改为单选：选中一个批次 → 5 个指标 + 分组柱状图 + 一个“导出报告…”按钮。 |

## 2. C 适配层仍采用的假设（需联调时核对）

| 编号 | 假设 | 代码位置 | 若实际不同怎么改 |
|---|---|---|---|
| **A-1** | A 的 `on_progress` 参数按文档描述是 `(processed, name)`，可带可选的 total 关键字 | `EngineScanService._worker.on_progress` | 改参数解包顺序即可；界面始终用 `ScanProgress(processed,total=0,name)` |
| **A-2** | `Scanner` 创建后、`run()` 前即可取得 `run_id`（文档提到 `job.run_id`） | `EngineScanService.start_scan` | 若必须 run 后才有，需要异步回填批次号（改适配器与 ScanPage 的启动时序） |
| **A-3** | `run_and_store` 接受文档列出的关键字 `code_version/rules_version/rule_sources/on_result/on_progress` | `EngineScanService._worker` | 按真实函数签名调整调用；回调和摘要字段不变 |
| **B-1** | `load_verified_pack(expected_version).rules/.info/.manifest` 字段名如文档；manifest 的 `files[].origin`、`rules[].engine_id` 可构造 D 的 `rule_sources` | `_rule_sources_from_manifest` | 按真实 manifest schema 改映射；无法映射就传 `rule_sources=None`（D 将不输出 public 推算值） |
| **D-1** | `evaluate` 返回 `{run,stats,all,public,groups}` 嵌套；也兼容 `all_accuracy` / `public_accuracy` 扁平键 | `evaluation_from_raw` | 只改这个纯函数即可；界面 `Evaluation/Statistics/GroupMetrics` 不变 |
| **D-2** | `query_results` 每行的命中列表名为 `rule_ids`/`rule_hits`/`hits`/`rules` 之一；命中项为字符串或带 `rule_id`/`engine_id` 的字典 | `_extract_rule_ids`、`file_result_from_row` | 改字段名映射 |
| **D-3** | `list_runs` 行含 `run_id/started_at/status/rules_version`（runs 表列名）；`evaluate.stats` 含 `files/hit/no_hit/error/timeout/cancelled/total_ms` 等计数 | `DatabaseDataService.list_runs`、`batch_record_from_raw` | 若真实 list_runs 已带计数，可直接读取、省掉逐行 evaluate |
| **D-4** | `export_report` 返回 4 个路径，顺序为 files、summary、groups、chart；或 dict/带同名属性的对象 | `export_report_from_raw` | 改返回值解析 |
| **D-5** | 规则筛选的候选 ID 来自 B 的稳定 `rule_id`；若 D 的 `hits.rule_id` 实际是带命名空间的引擎 ID，需改用该批次的原始/映射 ID | `ResultsPage.rule_combo` + `ResultQuery.rule_id` | 在适配层按批次 manifest 映射，或让 D 的 query_results 接受稳定 ID |
| **B-2** | B 文档建议校验/导入/发布在工作线程执行；当前 C 同步调用（Mock 下瞬时） | `RulesPage.reload/validate_rules/import_rule_file/toggle_rule` | 接真实 B 后可用 QThreadPool 包一层，成功/失败用信号回主线程刷新（接口不变） |
| **D-6** | 当前 `list_runs` 为补齐批次表计数，会对每页最多 20 个 run 各调用一次 `evaluate` | `DatabaseDataService.list_runs` | 若 D 的 list_runs 已提供 counts，或改表列，可去掉逐行 evaluate |

**已由实际接口文档确认、无需再协商**：A 的回调/取消/落库顺序，B 的字段/导入/启停/验证/已验证包，D 的表结构/分页/统计口径/导出四文件与 running 禁导出规则。
