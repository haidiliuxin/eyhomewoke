# D 模块接入与字段说明

## 本地验收

在项目根目录执行以下命令。D 的存储、统计、导出和演示只依赖 Python 3.10+ 标准库。引擎联调测试需要先安装根目录 requirements.txt 中的依赖。

```powershell
python demo_d.py
python -m unittest -v
```

每次演示都在 `reports/demo-*/` 创建独立数据库和标签表，报告位于其中的 `report-*/`。演示不读取真实样本。12 条文件记录中，9 条完成，失败、超时、取消各 1 条。完成记录含 1 条重复内容，所以覆盖率为 9/12，独立评估集有 8 个散列。全部规则的 TP、FP、TN、FN 依次为 3、1、3、1。以上数值只用于核对程序逻辑。

## A 接入扫描回调

每次扫描创建一个 Scanner。将下列函数放在扫描工作线程中调用。数据库和导出目录应放在扫描目标之外，避免扫描过程中读到持续变化的数据库文件。

```python
from database import Database, run_and_store
from engine import Scanner, load_rules

def scan(target, enabled_dir, code_version, rules_version, sources, show_row, progress):
    job = Scanner(load_rules(enabled_dir))
    with Database("history.sqlite") as db:
        return run_and_store(
            db, job, target, code_version=code_version, rules_version=rules_version,
            rule_sources=sources, on_result=show_row, on_progress=progress,
        )
```

- `run_and_store` 记录目标、超时秒数和文件大小上限，先落库再通知界面。它返回 A 的原始摘要。停止按钮应持有本次任务的 `job` 并调用 `job.cancel()`。回调发生异常时，批次标为 failed，已提交的记录保留，异常继续抛给调用方。
- 若已有自己的任务管理，可按顺序调用 `db.start_run(job.run_id, code_version=..., rules_version=..., config={...}, rule_sources=...)`、`job.run(target, on_result=db.save_row)` 和 `db.finish_run(job.run_id, status)`。需在取消和异常路径结束批次。批次状态与文件状态分开。
- B 提供与本批次规则版本对应的字典，例如 `{"r0:Demo": "public", "r1:Course": "custom"}`。键必须与引擎返回的完整 ID 一致。命名空间受文件排序影响，不能跨版本套用。缺少映射时传 `None`。不根据规则名猜测来源。
- SQLite 使用 WAL 模式。扫描线程和界面查询线程各自创建连接，使用同一数据库路径。每次写入文件和其全部命中在同一事务中完成。请勿将标签传给扫描器。

## C 查询与导出

```python
from database import Database
from evaluation import import_labels, evaluate
from reporting import export_report

def history(path, run_id, label_csv, output_dir):
    with Database(path) as db:
        batches = db.list_runs(page=1, page_size=20)
        page = db.query_results(run_id, verdict="hit", page=1, page_size=50)
        if label_csv:
            import_labels(db, label_csv)
        data = evaluate(db, run_id)
        paths = export_report(db, run_id, output_dir)
        return batches, page, data, paths
```

- 两种分页都返回 `{"total": 总条数, "items": 当前页列表}`。页码从 1 开始，每页 1 至 1000 条。批次按开始时间倒序，含 processed 回调数。结果按写入顺序，可组合 run_id、verdict、status、rule_id 进行精确筛选。省略条件表示不限。筛选一条规则后仍返回该文件的全部命中。
- `evaluate` 返回 run（元数据）、stats（执行统计）、all（全部规则指标）、public（公开规则推算值）、groups（每组含 group_name、all、public）。扫描中可读取阶段数据，报告仅允许在批次结束后导出。界面将 None 显示为“—”，将 no_hit 显示为“未命中”。
- `export_report` 在所选目录下新建子目录，返回 files、summary、groups、chart 四个绝对路径。依次对应逐项明细 CSV、单批汇总 CSV、分组指标 CSV 和 SVG 对比图。CSV 使用 UTF-8 BOM，规则列表为 JSON 数组。文本若可能触发表格公式会加单引号。批次汇总含目标路径，分享前检查隐私。不要提交实际扫描库、标签或样本。

## SQLite 表和字段

| 表 | 字段与含义 |
| --- | --- |
| runs | run_id 为批次主键。started_at、ended_at 为 UTC 时间。status 为 running、completed、cancelled 或 failed。code_version、rules_version 记录版本。config 保存 JSON 配置。has_sources 表示是否提供来源映射。 |
| results | seq 为内部主键，run_id 和 sample_id 联合唯一。name 为名称，entry_kind 为 file 或 directory，sha256 为小写散列，未能读取时可为空。status 为 ok、error、timeout 或 cancelled。只有 ok 有 hit 或 no_hit 判定。error_code 为错误原因，elapsed_ms 为毫秒耗时。 |
| hits | seq 关联结果，rule_id 为含命名空间的规则 ID。二者联合唯一。 |
| rule_sources | run_id 和 rule_id 联合唯一，source 为 public 或 custom。 |
| labels | sha256 为全库唯一主键，label 为真值，group_name 为分组，split 区分评估和开发。 |

## 标签与统计口径

导入 UTF-8 CSV。可以只提供 sha256、label 两列，group_name 默认为“未分组”，split 默认为 test。以下示例用虚构散列展示格式。

```csv
sha256,label,group_name,split
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,malicious,2025_2,test
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,benign,正常文件,test
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,malicious,课程样本,development
```

同一散列、标签、分组及用途完全相同时跳过重复行。格式错误或与已有记录冲突时，整份导入回滚。成功时返回 inserted 和 duplicates。全库共享一份标签，后续补充标签后重新计算会包含新匹配项。制定规则用过的文件应标为 development。跨年度重复样本应先确定唯一归属，不能直接相加多个批次的去重数。

| 指标 | 计算方式 |
| --- | --- |
| files、ok、hit、no_hit | 按文件记录计数。多条命中只算一个 hit。目录访问错误单列为 directory_errors。 |
| error、timeout、cancelled | 分别记录失败、超时、取消的文件数，均不进混淆矩阵。 |
| coverage | ok / files。只覆盖引擎已经回调的文件，停止后未遍历的文件数量未知。 |
| total_ms、mean_ms | 所有已回调文件的耗时总和、平均值，含失败和重复项，排除目录错误。与批次起止时间之差可能不同。 |
| unique_ok、duplicates | 每批每个 SHA-256 取第一条成功记录。duplicates 为 ok 减去 unique_ok。 |
| unlabeled、development | 去重后缺少标签或仅用于规则开发的记录，各自单列。 |
| n、tp、fp、tn、fn | 仅评估有 test 标签的去重成功记录。恶意为正类。TP 为恶意命中，FP 为正常命中，TN 为正常未命中，FN 为恶意未命中。 |
| accuracy、fpr、fnr、recall | 分别为 (TP+TN)/n、FP/(FP+TN)、FN/(TP+FN)、TP/(TP+FN)。均为 0 到 1 的比例。分母为零返回 None，CSV 留空。 |

汇总与分组表用 all_ 和 public_ 前缀区分两种口径。public 统计在同一批评估文件中只保留公开规则命中。若未传来源表，或评估记录存在未映射的命中（unknown_hits 大于零），则不输出推算值。该对比假设公开规则独立于自编规则，无法还原另一批实际运行的耗时、超时或规则依赖变化。需要实测时，应在统一测试阶段分两次运行并分别保留版本和结果。
