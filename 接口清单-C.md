# C｜接口清单（按 A/B/D 实际接口文档更新）

依据 2026-12-25 收到的 [A模块README.md](A模块README.md)、[B模块接口文档.md](B模块接口文档.md)、[C模块接口README.md](C模块接口README.md) 重写。
参数含义与实现功能的逐项对照、原草案与实际接口的差异、字段/状态码映射见 [ABD接口对齐-C.md](ABD接口对齐-C.md)。
页面功能与接口的对应见 [界面功能与接口映射.md](界面功能与接口映射.md)。

> `ui/contracts.py` 里的 `ScanService / RuleService / DataService` 是 **UI 使用的适配接口**；
> 实际 A/B/D 的原始类与函数由 `ui/real_backend.py` 调用并转换（真实模块不存在时也可用 Mock 演示）。

## 1. C 实际调用的 A 接口（engine）

| 接口 | 参数/返回 | 实现的功能 |
|---|---|---|
| `engine.Scanner(rules)` | `rules`：B 的 `VerifiedPack.rules`（已编译 `yara.Rules`） | 每一批扫描创建一个 Scanner/job；job 提供 `run_id` |
| `job.run(target, on_result=..., on_progress=...)` | `target`：单个文件或目录路径（`str`）；`on_result(row: dict)`；`on_progress(processed, name)`（文档描述：已处理数、文件名；没有总数参数）；返回原始摘要 | 在**工作线程**调用，后台执行单目标扫描并回调每个文件 |
| `job.cancel()` | 无参数 | “停止扫描”按钮调用；协作式取消；未处理项不产生记录 |
| A 的 `on_result(row)` 字典 | `run_id`、`sample_id`、`name`、`sha256`、`status`（ok/error/timeout/cancelled）、`verdict`（hit/no_hit，仅 ok 有）、`rule_ids`（形如 `r18:LNKR_JS_a`）、`error_code`、`elapsed_ms` | C 的 `file_result_from_row()` 转成 `FileResult` 显示；D 先落库再回调界面 |
| A 的摘要 | `run_id`、`processed`、`cancelled` | 判断批次结束状态：`cancelled=True`→取消；异常→失败；否则完成 |

补充：
- A 文档：`load_rules(dir)` 也可编译规则目录；但 B 文档要求扫描前必须加载**已验证包**，所以 C 统一用 `RuleService.load_verified_pack(expected_version).rules` 传给 Scanner。
- `Scanner.run` 一次接收**一个 target**；C 的扫描页目标改为单选（文件或目录）。工作线程用 `database.run_and_store(db, job, target, code_version=..., rules_version=..., rule_sources=..., on_result=..., on_progress=...)` 串起 A 和 D。
- 进度的 total 恒为 0（A 进度回调未给总数）：界面用忙碌进度条 + “已处理 N 个文件（总数未知）”；不伪造百分比。

## 2. C 实际调用的 B 接口（rule_manager.RuleService）

| 接口 | 参数/返回 | 实现的功能 |
|---|---|---|
| `list_rules(*, kind=None, category=None, source=None, enabled=None, origin=None, rule_id=None)` | 条件精确匹配，`None` 不限；返回 `list[RuleInfo]` | 规则页列表（C 本地再按类型/来源类别/分类/来源/状态/关键字筛选）；扫描页统计 YARA 数；结果页规则筛选候选 |
| `get_package_info()` / `get_rule_pack_info()` | `RulePackageInfo(profile, version, rule_ids, path)`；无包为空对象 | 显示规则包版本与启用规则数 |
| `verify_rule_pack(expected_version=None)` | 通过校验返回 `RulePackageInfo`；无包/版本不匹配/清单或内容不符抛 `RuleError` | 扫描页刷新、启动前独立校验；无可用包时禁用“开始扫描” |
| `load_verified_pack(expected_version=None)` | `VerifiedPack(info, rules, manifest)`（仅适配器内部使用） | `EngineScanService.start_scan` 取已编译规则；从 manifest 构造 D 的 `rule_sources` |
| `import_rules(path: str\|Path)` | 支持 `.yar/.yara/.yml/.yaml`，单文件；返回 `RuleImportResult(added_rule_ids, duplicate_rule_ids, compile_errors)`；解析失败项不写库 | 规则页“导入规则…”：显示新增、重复 ID、编译错误；YAML 为 Sigma（每个文件一条） |
| `set_rule_enabled(rule_id, enabled)` | 返回 `None`；设置同文件整组状态并发布当前配置 | 规则页启用/停用；随后刷新规则列表与规则包版本 |
| `affected_rule_ids(rule_ids: Iterable[str])` | 返回 `tuple[str,...]`：同一文件联动的全部规则（含已处于目标状态的成员）；未知 ID 或 Sigma 抛 `RuleError` | 启停前用确认框展示联动名单；取消则不调用写入 |
| `validate_rules()` | `list[CompileError]`；校验所有已收录文件，包括停用项；空列表=通过 | 规则页“验证规则”按钮；逐条显示错误或提示通过 |

`RuleInfo` 实际字段：`rule_id`（全局稳定 ID）、`name`、`category`、`source`、`enabled`、`package_version`（只有当前发布包条目有值）、`compile_errors: tuple[str,...]`、`kind`（yara/sigma）、`origin`（public/custom/sigma/local）、`reason`（停用原因）、`group_ids`（联动范围）。C 的界面模型 `ui.contracts.RuleInfo` 字段与之对应，额外字段带默认值便于 Mock。

`CompileError(rule_id: str|None, message: str)`；`RulePackageInfo(profile, version, rule_ids, path)`。

C 目前没有调用（B 提供但界面暂未用）：`get_rule`、`get_source`（来源证据/参考/局限/许可详情，后续可加到规则详情）、`enable_rule/disable_rule`、`set_rules_enabled`、`get_statistics`、`build_rule_pack`、`load_verified_rules`。标签/规则开发由 B/D 的流程负责。

## 3. C 实际调用的 D 接口（database / evaluation / reporting）

| 接口 | 参数/返回 | 实现的功能 |
|---|---|---|
| `Database(path)`（`with` 上下文） | `DatabaseDataService(db_path)` 每次查询新建连接（D 文档：各线程各自连接；SQLite WAL） | 历史查询、评测、导出的数据库连接 |
| `db.list_runs(page=1, page_size=20)` | 两种分页都返回 `{"total": 总条数, "items": [...]}`；页码从 1 开始，每页 1–1000，按开始时间倒序 | 历史页批次列表；结果页批次下拉（取第 1 页 50 条）。适配层按 runs 表字段读取并在需要时逐行 evaluate 取文件/判定计数 |
| `db.query_results(run_id=..., verdict=..., status=..., rule_id=..., page=..., page_size=...)` | 返回 `{"total", "items"}`，按写入顺序；条件可组合精确筛选，省略=不限；筛一条规则仍返回该文件的全部命中 | 结果页的 D 分页查询；C 把 verdict 转成 hit/no_hit、status 转成 ok/error/timeout/cancelled 再传；空/None 条件不传 |
| `evaluation.evaluate(db, run_id)` | 返回 `run`（元数据）、`stats`（执行统计）、`all`（全部规则指标）、`public`（公开规则推算值）、`groups`（每组含 group_name、all、public） | 历史页选中**一个批次**：5 个指标 + 分组准确率图表。扫描中可读阶段数据；报告仅批次结束后导出 |
| `reporting.export_report(db, run_id, output_dir)` | 在 `output_dir` 下新建子目录，返回 **4 个绝对路径**：files、summary、groups、chart（SVG） | 历史页“导出报告…”：用 `QFileDialog.getExistingDirectory` 选目录→调用→提示 4 个文件名；running 批次禁用/拒绝 |
| `evaluation.import_labels(db, label_csv)` | 可选封装在 `DatabaseDataService.import_labels` | C 界面当前**不提供**标签导入按钮；由实验/评测流程使用 |

**统计口径（D 文档，界面原样显示，不重算）**：
- `stats`：`files, ok, hit, no_hit, directory_errors, error, timeout, cancelled, coverage, total_ms, mean_ms, unique_ok, duplicates, unlabeled, development, ...`
- `all`：`n, tp, fp, tn, fn, accuracy, fpr, fnr, recall`；`coverage = ok/files`；`accuracy=(TP+TN)/n`、`fpr=FP/(FP+TN)`、`fnr=FN/(FP+FN)`、`recall=TP/(TP+FN)`（分母为 0 → `None`）。
- 界面显示：`None` → “—”；`no_hit` → “未命中”；只有 ok 才有判定；error/timeout/cancelled 单列，不进混淆矩阵；多条命中一个文件只算一个 hit。
- 历史页指标映射：准确率←`all.accuracy`，误报率←`all.fpr`，漏报率←`all.fnr`，覆盖率←`stats.coverage`（回退 `all.coverage`），耗时←`stats.total_ms`。

## 4. C 的 UI 适配接口（`ui/contracts.py` / `ui/real_backend.py`）

| 适配接口 | 参数/返回 | 由谁实现 |
|---|---|---|
| `ScanService.start_scan(request, listener) -> str` | `request=ScanRequest(targets=(单个路径,), rule_config=RuleConfig(package_version, enabled_rule_ids=None))`；`listener=ScanListener`（on_progress/on_file_result/on_finished） | `EngineScanService`（把 B.load_verified_pack → A.Scanner → D.run_and_store 串起来） |
| `ScanService.stop_scan(batch_id)` | 批次号 | 同上（调用 `job.cancel()`） |
| `RuleService.*` | 见第 2 节（`list_rules/get_package_info/verify_rule_pack/load_verified_pack/import_rules/set_rule_enabled/affected_rule_ids/validate_rules`） | 直接用真实 `rule_manager.RuleService`（方法名一致）；Mock 同签名 |
| `DataService.list_runs(page, page_size) -> Page[BatchRecord]` | 把 `{"total","items"}` 转成 `Page`；映射 run 状态与字段 | `DatabaseDataService` |
| `DataService.query_results(query: ResultQuery) -> Page[FileResult]` | `ResultQuery(batch_id, verdict, rule_id, status, page, page_size)`；内部转成 D 的 `run_id/verdict/status/rule_id` | `DatabaseDataService` |
| `DataService.evaluate(run_id) -> Evaluation` | `Evaluation(run_id, statistics: Statistics, groups: tuple[GroupMetrics,...])` | `DatabaseDataService`（调用 `evaluation.evaluate` 归一化） |
| `DataService.export_report(run_id, output_dir) -> ExportReport` | `ExportReport(files, summary, groups, chart)` 四个绝对路径 | `DatabaseDataService`（调用 `reporting.export_report`） |

状态/字段映射详见 [ABD接口对齐-C.md](ABD接口对齐-C.md) 第 2 节（ok→完成、error→失败、no_hit→未命中、running→运行中、None→“—”，run_id→batch_id、sample_id→file_id、name→path、error_code→error 等）。

## 5. C 对外提供的接口

| 接口 | 参数/返回 | 功能 |
|---|---|---|
| `ui.app.create_main_window(scan_service, rule_service, data_service, parent=None)` | 三个服务对象；返回 `MainWindow` | 构造主窗口并注入服务；不 show、不进事件循环 |
| `ui.app.run_ui(scan_service, rule_service, data_service)` | 同上；返回事件循环退出码 | 复用/创建 QApplication，show 主窗口并 exec；设置 Fusion、微软雅黑字体 |
| `ui.real_backend.build_real_services(db_path, code_version="")` | 数据库路径、代码版本字符串 | 真实模块在仓库根目录时的便捷工厂：返回 `(EngineScanService, rule_manager.RuleService, DatabaseDataService)` |
| `ui.contracts`（`ui.contracts.py`） | 枚举/数据类：`ScanStatus, Verdict, ScanProgress, FileResult, ScanFinished, ScanRequest, RuleConfig, RuleInfo, RulePackageInfo, CompileError, RuleImportResult, BatchRecord, ResultQuery, Statistics, GroupMetrics, Evaluation, ExportReport, Page` 等 | 界面适配模型；真实 A/B/D 的原始字典由 `real_backend` 映射到这些类型 |
| 用户在界面上的操作 | 文件/目录选择、扫描、筛选、规则导入/启停/验证、统计图表、报告导出 | C 的最终交付“桌面窗口及操作流程、图文用户手册” |

**建议的 A main.py 接入**：

```python
from ui.app import create_main_window, run_ui
from ui.real_backend import build_real_services

scan_service, rule_service, data_service = build_real_services("history.sqlite", code_version="...")
raise SystemExit(run_ui(scan_service, rule_service, data_service))
```

（也可以自己构造 `EngineScanService / RuleService / DatabaseDataService` 再注入；见 `实现说明-C.md`。）

## 6. 仍需与 A/B/D 联调的少量假设

1. A 的 `on_progress` 精确参数顺序（适配器按 `(processed, name)`，兼容关键字/可选第三参）。
2. `Scanner` 在 `run()` 前是否已有 `run_id`（适配器 start_scan 返回前读取 `scanner.run_id`）。
3. D 的 `evaluate` 精确结构（已同时兼容嵌套和 `all_*` 扁平回退；真实结构不同只需改 `evaluation_from_raw`）。
4. D 的 `query_results` 行中命中列表字段名（兼容 `rule_ids/rule_hits/hits/rules`）；**规则筛选候选目前取 B 的稳定 ID，如 D.hits.rule_id 是带命名空间的 engine ID，需改为该批次原始 ID 或做映射**。
5. `list_runs` 条目字段（按 runs 表列名读取）；适配层会逐行 evaluate 取计数（20 行/页，性能可再优化）。
6. B 的校验/导入/发布目前在 UI 主线程同步调用（文档建议放工作线程；Mock 下瞬时完成，接真实 B 时可加线程池，不改接口）。
7. `rule_sources` 由 manifest 的 `origin` / `rules[].engine_id` 构造（按 B 文档示例）；真实 manifest 字段不同再调整。
