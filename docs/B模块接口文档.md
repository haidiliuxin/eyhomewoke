# B 模块接口文档

从 `rule_manager` 导入 `RuleService` 并无参构造，或通过 `RuleService(state_dir=...)` 指定可信的独立状态目录。服务不引用 Qt，方法同步运行。C 在工作线程完成校验、导入和发布，再通过信号刷新页面。首次列表需要检查本地文件。桌面进程内写操作加锁，多个进程同时写同一个库暂不支持。

## A 的校验与加载

| 调用 | 返回值与约束 |
|---|---|
| `verify_rule_pack(expected_version=None)` | 返回通过校验的 RulePackageInfo。无包、指定版本不匹配、清单或内容不符时抛出 RuleError |
| `load_verified_rules(expected_version=None)` | 返回用同一次校验的内存快照编译的 yara.Rules。适用于引擎测试 |
| `load_verified_pack(expected_version=None)` | 返回 VerifiedPack，含 info、rules 和 manifest 原始字节。推荐正式扫描使用 |
| `pack.annotate_result(row)` | 输入 A 的回调字典，返回保留原字段的副本，增加 package_version 和 rule_hits。映射缺失时抛出 RuleError |

expected_version 是可选的完整版本字符串，只允许选择当前包。省略时使用此次调用读取的状态。上述方法不跨调用复用磁盘快照。请按[使用说明](B模块使用说明.md)一次取出规则和清单。无包时 get_package_info 仍返回空对象。

## C 的接口

| 方法及入参 | 返回和行为 |
|---|---|
| `list_rules(*, kind=None, category=None, source=None, enabled=None, origin=None, rule_id=None)` | `list[RuleInfo]`。除布尔型 enabled 外均为字符串，多个条件精确匹配，None 表示不限 |
| `get_rule(rule_id: str)` | 单个 `RuleInfo`，未知 ID 抛出 `RuleError` |
| `get_source(rule_id: str)` | 字符串字典，包括来源、相对文件名、摘要、默认及当前状态。公开规则含 url、commit、license 等，课程规则含 evidence、reference、limitation |
| `import_rules(path: str 或 Path)` | `RuleImportResult`。单文件导入，支持 .yar、.yara、.yml、.yaml。YARA 可含多条规则，Sigma 每个文件一条 |
| `set_rule_enabled(rule_id: str, enabled: bool)` | 返回 None。设置同文件组的状态并发布当前配置 |
| `enable_rule(rule_id)`、`disable_rule(rule_id)` | 上述方法的便捷形式，返回 None |
| `affected_rule_ids(rule_ids: Iterable[str])` | 返回 tuple[str, ...]，在写入前展开全部同文件成员并去重，包含已经处于目标状态的联动成员。未知 ID 或 Sigma 会抛出 RuleError |
| `set_rules_enabled(rule_ids: Iterable[str], enabled: bool)` | 返回 None。先确认全部 ID 有效，再整批应用一次。传入 Sigma 或未知 ID 会取消整个操作 |
| `validate_rules()` | `list[CompileError]`，检查所有已收录文件，包括停用项。空列表表示各文件校验通过 |
| `build_rule_pack(profile: str = "public_and_custom")` | 发布并返回 `RulePackageInfo`。配置见[使用说明](B模块使用说明.md) |
| `get_package_info()`、`get_rule_pack_info()` | 当前 `RulePackageInfo`，存在当前版本时完整验包，损坏则抛出 RuleError |
| `get_statistics()` | `dict[str,int]`。yara、sigma、enabled、disabled、published、errors 及非空 YARA 来源计数 public、custom、local |

`RuleInfo` 的 `rule_id` 为全局稳定 ID，`name` 为原名称或标题，`category` 为分类，`source` 为项目名或出处，`origin` 取 public、custom、sigma、local。`kind` 为 yara 或 sigma。`enabled` 反映规则库开关。只有属于当前发布包的条目才有 `package_version`。`reason` 表示停用原因，`compile_errors` 为错误字符串元组，`group_ids` 为联动范围。

`RulePackageInfo` 含 `profile`、`version`、`rule_ids: tuple[str, ...]` 和 `path: Path | None`。无包时版本为空字符串、ID 为空元组、路径为 None。`RuleImportResult` 含 `added_rule_ids`、`duplicate_rule_ids` 和 `compile_errors` 三个元组，最后一个元素类型为 `CompileError(rule_id, message)`。解析失败时规则名可能未知，ID 为 None，消息含文件名及解析器返回的行号或原因。失败项不写入库。导入以外的操作由 C 捕获 `ValueError`（含 `RuleError`）和 `OSError`。

```python
from rule_manager import RuleService

service = RuleService()
for item in service.list_rules(kind="yara", category="Lab7"):
    print(item.name, item.source, item.enabled, item.compile_errors, item.group_ids)

def import_one(path):
    result = service.import_rules(path)
    if result.compile_errors:
        return [e.message for e in result.compile_errors]
    if result.duplicate_rule_ids:
        return ["重复规则 " + rid for rid in result.duplicate_rule_ids]
    return ["已导入，默认停用 " + rid for rid in result.added_rule_ids]

def preview(rule_id):
    return service.affected_rule_ids([rule_id])

def toggle(rule_id, checked):
    service.set_rule_enabled(rule_id, checked)
    return service.list_rules(), service.get_package_info()
```

C 可按接口草案把 `version` 传入 `ScanRequest.rule_config.package_version`。B 的数据类字段兼容该草案，仓库当前尚无 `ui/contracts.py`。A 的 `Scanner` 接收已编译的规则，暂未实现按稳定 ID 临时筛选的 `ScanRequest`。若增加批次专用选择，应先生成对应清单，避免只在展示时过滤结果。

列表及统计使用本地状态和按文件时间、大小、标识及索引维护的展示缓存，不作为允许启动的依据。显式 validate_rules 重新读取规则源文件。点击扫描前必须独立加载已验证包。多规则文件启停时，先用 preview 展示联动名单，完成操作后刷新这些行和包信息。

## D 的映射与统计

A 回调字典的 `rule_ids` 形如 `r18:LNKR_JS_a`。按该批次实际加载的清单映射，保存 `run_id`、版本、配置、样本摘要、原命中 ID、稳定 ID 和来源。使用下面的函数为每批构造一次索引。

```python
import json

def index_for_batch(pack):
    doc = json.loads(pack.manifest)
    if doc["version"] != pack.info.version:
        raise ValueError("批次与清单版本不一致")
    return {r["engine_id"]: (r["rule_id"], f["origin"], f["source"], r["author"])
            for f in doc["files"] for r in f["rules"]}

# index = index_for_batch(pack)
# hits = [index[raw] for raw in row["rule_ids"]] if row["status"] == "ok" else []
```

每次保存 pack.manifest 原始字节和 pack.info.version。增强后的 rule_hits 每项有 engine_id、rule_id、name、category、author、origin、source、license 和 url。C 的命中行、D 的结果导出及其他匹配消息须保留作者。映射缺失视为版本异常，不能猜测来源。公开和课程配置使用相同引擎、超时、大小限制和去重清单，固定公开规则内容与开关。按 SHA-256 配对，比较新增命中文件以及每条规则贡献。文件命中多条只计一次。仅 `ok` 纳入判定，`error`、`timeout`、`cancelled` 单列。分开报告设计用样本和独立评估集，有可靠标签后再统计准确率、误报率和漏报率。
