# C｜实现说明（已按 A/B/D 实际接口对齐）

按 [接口清单-C.md](接口清单-C.md)、[界面功能与接口映射.md](界面功能与接口映射.md) 实现 PySide6 四页界面；
依据 2026-12-25 的 [A模块README.md](A模块README.md)、[B模块接口文档.md](B模块接口文档.md)、[C模块接口README.md](C模块接口README.md) 完成对齐，详见 [ABD接口对齐-C.md](ABD接口对齐-C.md) 和 [默认约定-C.md](默认约定-C.md)。

当前工作区没有 A/B/D 的 `.py` 实现，所以演示用 `ui/mocks.py` 的 Mock；真实适配层 `ui/real_backend.py` 按文档写成，并用符合文档形状的假模块做了映射测试。

## 1. 已实现的功能（对齐后）

| 页面 | 已实现 |
|---|---|
| 扫描任务 | 扫描目标**单选**（一个文件或递归目录；对齐 A 的 `Scanner.run(target)`）；显示规则包版本/启用 YARA 规则数（`verify_rule_pack` 独立校验，启动前再校验一次）；开始/停止；进度条、已处理数、当前文件、批次号、空闲/扫描中/正在停止/完成/失败/取消；`total=0`（A 进度无总数）用忙碌进度条 + “已处理 N 个文件（总数未知）”；“查看结果” |
| 结果查询 | 最近批次下拉（`list_runs` 第 1 页 50 条）；扫描中实时追加 A 的 `on_file_result` 缓冲；结束后改用 D `query_results`；判定（命中/未命中）、规则 ID、文件状态（完成/失败/超时/取消）筛选；每页 20/50/100 分页；详情显示 run_id、sample_id、状态、判定、命中规则、耗时、名称、SHA-256、error_code；未完成判定“—”，不显示“安全” |
| 规则管理 | 列：启用、规则 ID、名称、类型（YARA/Sigma）、分类、来源、规则包版本、编译错误；统计卡：总数/已启用/版本/错误数；筛选：类型、来源类别（public/custom/sigma/local）、分类、来源、状态、关键字；导入 `.yar/.yara/.yml/.yaml`；`validate_rules()`“验证规则”；YARA 启停前用 `affected_rule_ids` 弹出联动确认；详情含停用原因、联动规则等 |
| 历史与统计 | 批次列表分页（计数来自 `evaluate.stats`）；**单选一个批次**后 `evaluate(run_id)`：准确率/误报率/漏报率/覆盖率/耗时（`None`→“—”）；分组准确率柱状图（QtCharts，按 `evaluate.groups` 的 all/public accuracy，显示为 %）；一个“导出报告…”按钮选目录 → D `export_report` 生成 files/summary/groups/chart 四个文件并显示路径；running 批次禁用导出；查看批次结果 |
| 主窗口 | 侧边导航 + 四页；`create_main_window(...)` / `run_ui(...)`；扫描事件桥接；页面切换刷新；初始窗口适配屏幕可用区域 |

## 2. 代码结构

```
大作业/
├── ui/
│   ├── contracts.py      # UI 适配契约与界面模型（Evaluation/ExportReport 等）
│   ├── real_backend.py   # 新增：对齐真实 A/B/D 的适配层（EngineScanService、DatabaseDataService、映射函数）
│   ├── formatting.py     # 显示格式化（状态/判定/比率/耗时；None→“—”）
│   ├── widgets.py        # Card、PageHeader、StatTile、InlineMessage、ElidedLabel
│   ├── style.py          # QSS 与图表配色
│   ├── scan_bridge.py    # ScanListener → Qt 信号（A 回调→主线程）
│   ├── scan_page.py      # 扫描任务页
│   ├── results_page.py   # 结果查询页（实时 + D query_results）
│   ├── rules_page.py     # 规则管理页
│   ├── history_page.py   # 历史与统计页（evaluate + QtCharts + export_report）
│   ├── main_window.py    # 主窗口、导航、事件桥
│   ├── app.py            # create_main_window / run_ui
│   └── mocks.py          # 开发/演示 Mock（与真实接口同签名/同形状）
├── ui_demo.py            # Mock 演示入口（不是最终 main.py）
├── tests/                # pytest + pytest-qt（53 个用例，含 real_backend 映射测试）
├── tools/capture_manual.py
├── docs/screenshots/     # 用户手册 11 张截图（更新后）
├── demo_files/ examples/ # 无害演示文本与示例规则
├── 用户手册.md、README.md、环境说明.md、提交清单-C.md
├── 接口清单-C.md、界面功能与接口映射.md、ABD接口对齐-C.md、默认约定-C.md、实现说明-C.md
└── A模块README.md、B模块接口文档.md、C模块接口README.md（收到的原文档）
```

## 3. 运行与测试

```bat
cd 大作业
.venv\Scripts\python.exe ui_demo.py
```

```bat
.venv\Scripts\python.exe -m pytest tests --tb=short
```

- 当前 **53 passed**（含 `tests/test_real_backend.py` 的字段映射/适配层测试）。
- `tests/conftest.py` 自动使用离屏 Qt，不弹测试窗口；`tmp_path` 使用项目内 `.test_tmp`（避开沙箱对 0o700 临时目录的限制）。
- 重新生成手册截图：`.venv\Scripts\python.exe tools\capture_manual.py`（需要可见桌面；截图写到 `docs/screenshots/`，会清掉旧 png 后生成 11 张）。

## 4. 接入真实 A/B/D

真实模块放在仓库根目录（可 import `engine`、`rule_manager`、`database`、`evaluation`、`reporting`）时，A 的 `main.py` 可这样接：

```python
from ui.app import run_ui
from ui.real_backend import build_real_services

scan_service, rule_service, data_service = build_real_services(
    "history.sqlite", code_version="<代码版本>"
)
raise SystemExit(run_ui(scan_service, rule_service, data_service))
```

或自行构造后注入：

```python
from rule_manager import RuleService
from ui.real_backend import DatabaseDataService, EngineScanService
from ui.app import create_main_window

db_path = "history.sqlite"
rule_service = RuleService()              # 需要独立状态目录可 RuleService(state_dir=...)
data_service = DatabaseDataService(db_path)
scan_service = EngineScanService(db_path, rule_service, code_version="...")
window = create_main_window(scan_service, rule_service, data_service)
window.show()
```

真实调用链（详见 [ABD接口对齐-C.md](ABD接口对齐-C.md)）：
- **开始扫描**：`RuleService.load_verified_pack(expected_version=package_version)` → `engine.Scanner(pack.rules)` → 工作线程 `database.run_and_store(db, job, target, code_version=..., rules_version=..., rule_sources=..., on_result=..., on_progress=...)`。
- **实时结果**：D 先落库，然后通过我们传入的 on_result 字典 → `file_result_from_row` → `ScanEventBridge` → 主线程结果页。
- **结束**：`run_and_store` 返回摘要；`cancelled`→取消、异常→失败，否则完成 → `on_finished` → 结果页自动 `query_results` 查 D。
- **停止**：`EngineScanService.stop_scan(run_id)` → `job.cancel()`。
- **查询/统计/导出**：`DatabaseDataService` 每次调用 `with Database(db_path) as db:`；`evaluation.evaluate(db, run_id)`、`reporting.export_report(db, run_id, output_dir)`；映射到界面模型见 `ABD接口对齐-C.md` 第 2 节。

## 5. 接口对齐中改变的 UI 行为（需要知道）

- **扫描目标单选**；原来“添加文件可多选”的草稿功能随 A 的 `run(target)` 单目标接口调整。
- **历史页单选**（不能再多选批次做对比）：D 的 evaluate/export_report 都按单个 run。
- **历史页导出**：从“逐文件 CSV / 批次汇总表 / 分组对比图”三个按钮改为一个“导出报告…”（选择目录），一次生成 4 个文件：files.csv、summary.csv、groups.csv、chart.svg；running 状态不可导出。
- **规则页**新增类型/来源类别列和筛选、验证规则按钮、联动确认；导入支持 Sigma YAML；Sigma 不进入扫描规则包。
- **缺失指标**统一显示“—”（原为“未计算”）。
- **扫描进度**：A 不给总数 → 显示已处理数 + 忙碌进度条；完成后批次表仍可显示 D 的计数。

## 6. 测试与验证

- `python -m pytest tests --tb=short` → **53 passed**。
- `tests/test_real_backend.py` 用符合文档形状的假 Database/engine/pack 验证：字段映射、状态码映射、evaluate 嵌套/扁平回退、list_runs/query_results/evaluate/export_report 适配、EngineScanService 的线程回调/取消/多目标拒绝。
- Windows 桌面成功生成更新后的 11 张手册截图（`09_history_stats`、`10_history_missing_metric`、`11_history_export` 为新行为）。
- `run_ui` 的 QApplication/事件循环 smoke test 返回 0（之前执行；接口对齐后主窗口构造由大量测试覆盖）。

## 7. 仍未完成/需联调

1. 用真实 A/B/D 模块跑统一测试：`ui/real_backend.py` 目前只对假模块测试过，个别签名细节仍见 [ABD接口对齐-C.md](ABD接口对齐-C.md) 第 6 节（on_progress 顺序、Scanner.run_id 时机、evaluate 精确结构、query_results 命中字段名、rule filter 的 ID 口径等）。
2. B 的校验/导入/发布文档建议放工作线程；当前 UI 同步调用，接真实 B 时若慢需包 QThread/QThreadPool（接口不变）。
3. `list_runs` 适配为了取计数会逐行 `evaluate`（每页最多 20 次）——接真实 D 后若性能不佳可按真实返回计数优化。
4. 统一测试后用真实界面重拍手册截图（当前截图为 Mock 演示数据，已在手册开头注明）。
