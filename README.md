# 恶意代码检测系统 · main 集成版

Windows / Python 3.11，使用可写的源码目录启动桌面版：

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
~~~

首次启动自动构建 public_and_custom 规则包，可能需要等待数秒。规则状态保存在 .rule-data/，历史在 history.sqlite。每次选择一个文件或一个目录，建议先扫描单独的无害文本，然后从历史页面查看结果并导出。不要将数据库或导出目录放入待扫描目录。未命中不等于安全。

main.py 不带参数启动真实桌面版；ui_demo.py 是模拟演示。带目标和 --rules 的命令行仅执行 A 的独立扫描，不写历史。pyproject 的安装包仅用于独立 CLI，桌面版请按上述源码方式运行。

开发检查：同一环境安装 requirements-dev.txt 后执行 python -m pytest。各分支说明为历史参考：[C](integration/C.md)、[D](integration/D.md)。以下为规则与引擎说明。
# 恶意代码静态检测系统

当前仓库包含 A 的文件扫描引擎和 B 的规则管理模块。支持单文件扫描、目录递归扫描、规则导入与启停、按版本发布和完整性校验。扫描只读取文件，不执行程序、不解压归档。Sigma 用于查询和展示日志规则，暂不参与文件扫描。桌面界面和数据库待接入。

## 安装与首次运行

需要 Python 3.10 或更高版本，推荐 Python 3.13。Python 3.10 使用基础 YAML 校验，3.11 起还会调用 pySigma。在仓库根目录执行以下命令。PowerShell 示例使用虚拟环境内的解释器，无需激活环境。

```powershell
python -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install -r requirements-b.txt
& $python -m rule_manager public_and_custom
```

`requirements-b.txt` 已包含 A 的 `requirements.txt`。首次发布会生成 `.rule-data/` 并打印版本目录。成功发布后，该版本成为当前包。也可用 `--state-dir` 指定可写目录，加载时给 `RuleService(state_dir=...)` 传入同一路径。

| 发布配置 | 包含的规则 | 默认启用数 |
|---|---|---:|
| `public_only` | 公开 YARA | 547 |
| `custom_only` | 课程 YARA | 19 |
| `public_and_custom` | 公开和课程 YARA | 566 |
| `with_imports` | 公开、课程和已启用的本地导入 YARA | 566 |

## 使用已验证的规则包

完成首次发布后，在根目录运行以下 Python 示例。示例只扫描一份临时无害文本。实际接入时，将 `target` 换成用户选择的文件或目录，确保扫描目标和规则目录分开。

```python
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from engine import Scanner
from rule_manager import RuleService

service = RuleService()
pack = service.load_verified_pack()
print(pack.info.profile, pack.info.version, len(pack.info.rule_ids))

def show_result(row):
    print(json.dumps(pack.annotate_result(row), ensure_ascii=False))

with TemporaryDirectory() as tmp:
    target = Path(tmp) / "hello.txt"
    target.write_text("Hello, world!", encoding="utf-8")
    job = Scanner(pack.rules)
    print(job.run(target, on_result=show_result))
```

已选择版本时，调用 `service.load_verified_pack(requested_version)`。校验失败会抛出 `RuleError`，应提示错误并停止启动。扫描使用返回的内存规则，批次记录使用同一个对象的 `pack.manifest`。匹配结果通过 `annotate_result` 补充稳定 ID、来源和作者，展示与导出时保留署名。

通过 `service.list_rules(kind="yara")` 查询规则，`service.import_rules(path)` 导入本地文件。新导入的规则默认停用。先用 `service.affected_rule_ids([rule_id])` 查看同文件联动范围，再调用 `service.set_rule_enabled(rule_id, True)` 启用并更新当前配置。启用的本地导入规则只在 `with_imports` 中发布。

## A 的独立命令行

单独使用引擎时，从根目录运行以下命令。`./input` 是待扫描文件或目录，`./enabled_rules` 是自行准备的可信 YARA 目录。

```sh
python -m pip install -r requirements.txt
python main.py ./input --rules ./enabled_rules --timeout 30
```

`python -m pip install .` 可安装 A 的 `eyscan` 命令。A 的 `load_rules` 对每个规则文件分配独立命名空间，禁用 include，编译失败会阻止启动。独立命令行向标准输出逐行写入 JSON，向标准错误写入批次摘要。它不校验 B 的清单，也不附加作者信息。使用 B 的规则库时按上方示例启动，切勿直接加载 `rules/` 或整个 `.rule-data/`。

## 目录与测试

| 路径 | 内容 |
|---|---|
| `engine/`、`main.py` | A 的扫描引擎与命令行入口 |
| `rule_manager/` | B 的规则查询、校验、启停、发布与加载 |
| `rules/public/`、`rules/custom/`、`rules/sigma/` | 公开 YARA、课程 YARA、Sigma 原文 |
| `rules/metadata/`、`rules/licenses/` | 来源索引、课程对应表和许可证 |
| `test_engine.py`、`tests/` | 自动化测试和本地性能测量 |
| `docs/` | [使用说明](docs/B模块使用说明.md)、[接口文档](docs/B模块接口文档.md)、[第三方许可](docs/第三方许可说明.md) |

安装完整依赖后，运行 `python -m unittest -v`。测试使用临时文件、合成数据和当前 Python 解释器文件。可选运行 `python -m tests.benchmark_rules` 测量加载耗时与进程峰值内存。

## 模块对接

- **A** 每批新建一个 `Scanner`，每个文件只回调一次。SHA-256 和匹配使用同一份内存快照。默认单文件上限为 128 MiB，超限记为 `error`。空目录返回零条记录。
- **B** 提供规则配置、稳定 ID 和版本清单。文件排序会影响 `rN` 命名空间，跨批次比较时按对应清单映射。
- **C** 在工作线程调用 `job.run(target, on_result, on_progress)`。进度回调接收已处理数和文件名，通过信号更新界面。`job.cancel()` 协作式停止，无法立即打断阻塞读写或正在进行的匹配。超时是单文件软限制。
- **D** 按 `run_id` 保存版本和清单。逐文件结果含 `sample_id`、`name`、`sha256`、`status`、`verdict`、`rule_ids`、`error_code`、`elapsed_ms`，增强后还含 `package_version` 和 `rule_hits`。仅 `ok` 记录有 `hit` 或 `no_hit` 判定，其他状态单列。目录访问错误也会产生记录。批次摘要含 `run_id`、`processed`、`cancelled`。回调异常向上抛出，调用方需处理存储故障。

## 未知 PE 样本评估（可选，尚未提供训练权重）

仅在隔离实验环境使用经授权、已独立标注的样本。Python 3.11 安装 requirements.txt 和 scikit-learn==1.9.1。准备 UTF-8 manifest.csv，列为 path,label,split,group。路径相对清单，1=恶意、0=正常；group 为恶意家族或正常产品系列，不可逐文件随机命名。不同来源的同家族需统一组名。两类都要有 train 和 test。示例仅说明格式：

~~~csv
path,label,split,group
dev/a.exe,1,train,familyA
dev/b.dll,0,train,productB
holdout/c.exe,1,test,familyC
holdout/d.dll,0,test,productD
~~~

排除参与自编规则设计或公开规则已知命中的开发样本，避免教材数据泄漏。按时间和家族划分，测试集建议至少各 1000 个独立样本；确认训练与测试均有多种来源，不要让正常文件全部来自系统目录。先冻结模型设置，封存的 test 仅做一次最终评估。调整后需换新测试集。
~~~powershell
python -m rule_manager public_and_custom
python train_pe.py manifest.csv model.json
$env:EY_PE_MODEL=(Resolve-Path model.json).Path
python main.py
~~~
命令行模式显式传 --model model.json。仅加载自己训练的可信模型。无模型仍为原规则引擎。仅支持 PE；不支持的输入回退到规则扫描。分数是树模型投票均值，不是已校准概率。训练脚本输出规则、模型、二者并集指标；建议同时检查平衡准确率、恶意召回及误报率。模型命中 ID 以 ml: 开头，不属于 YARA 规则，按来源评估以训练脚本输出为准。

## Elastic 增量规则

来源：Elastic protections-artifacts，固定版本 d9ef7f6763e0ce52015f7b8ec398fd4e31697000。40 个原始文件共 76 条，来源和摘要见 rules/metadata/public.csv，许可见 rules/licenses/elastic.txt。已有安装须执行 python -m rule_manager public_and_custom 重新发布并重启。实验规则 experimental/ransom_context.yar 仅单独验证，不进入默认判定。它组合 PE 头、勒索文本、付款和密码 API 字符串，不能证明实际行为。

## 可选三模型试验版
在项目根目录用 PowerShell 设置 $env:EY_PE_MODEL=(Resolve-Path models/hybrid-pdf-pilot.json).Path 后运行 python main.py。CLI 使用 --model models/hybrid-pdf-pilot.json。已有安装先执行 python -m rule_manager public_and_custom。默认不启用模型。
models/ 内为 PE、候选脚本与 PDF 三模型权重及来源分类指标，非独立恶意标签准确率。额外无害 PDF 中误报 4/24；禁止依此自动删除文件。安装 reportlab 后运行 python pdf_sanity.py 可生成 pdf-check.json。训练使用 scikit-learn 1.9.1，原始样本和训练特征未上传。

PDF 增强：仅训练集加入 50 份 ReportLab 链接文档。复用既有留出集仅作回归比较，不代表新的独立评测。安装 reportlab、pymupdf 后执行 python pdf_sanity.py 以及 python pdf_controls.py models/hybrid-pdf-pilot.json，分别检查 24 份原对照与 40 份另一生成器对照。后者不参与训练。模型仍需手动启用。

### PE 第二轮（同一可选权重文件）
PE 分类器改为 144 棵随机森林，阈值保持 0.5。模型标志 pe_float32 对齐 scikit-learn 输入精度。脚本、PDF 权重未改。models/pe-comparison.json 为最新 PE 对照，metrics.json 的 PE 指标属于首轮。基线为 a427db3。原始样本及数值训练集不入库。
训练数据 949 个年度包来源 PE 与 1337 个软件对照；Git 加入训练，Office 加入验证。使用未参与选择的 219 个 2025_2 PE 和 290 个不同产品对照作新增评估。按 SHA-256 和特征向量去重，但未核实家族标签。新增抽样范围 1 KiB 至 256 KiB，不代表全部 PE。不要用模型输出自动删除文件。

### 联合扫描及对照评估

直接运行 python main.py，在扫描页勾选“启用机器学习（试验）”即可使用仓库自带模型，无需配置变量。若设置了 EY_PE_MODEL，将优先使用指定文件并默认选中；取消勾选后本批只扫描 YARA。不要加载不可信模型。

- 仍为任一命中即提示。详情页显示判定依据和分数，分数并非恶意概率。仅模型命中需人工复核；未命中不等于安全。
- files.csv 的 evidence 取值：both 双命中、yara 仅规则、model 仅模型、none 未命中。ml_state 区分 scored、disabled 和 unsupported。旧记录没有此信息，不推测补填。
- summary.csv 的 evidence_* 和 ml_* 为本批成功文件计数，含重复文件。paired_yara_*、paired_model_*、paired_combined_* 为同一批已打分、有 test 标签、按 SHA-256 去重的文件分别计算的指标；yara 含公开和自编规则。未评分文件不作为模型阴性。paired_model_n 为零时不能比较。all_* 仍按全部有效测试标签计算，分母可能不同。
- 首次运行会自动向 SQLite 添加 scan_evidence 表，无需删除原库。旧批次没有新的配对指标。保留原始报告以便复核。

## 行为监控（Windows，手动开启）

使用 Python 3.11，更新依赖 python -m pip install -r requirements.txt，启动 python main.py。打开“行为监控”→“启动监控”，看到“监控中”后开始接收新事件。前提是系统已有 Sysmon 且当前账号可读取 Microsoft-Windows-Sysmon/Operational；不修改审计设置。离开页面仍监控，停止或退出时关闭订阅。进程双击按 ProcessGuid 筛选本进程及直接子进程创建事件，不依据 PID 猜测。仅保留最近 2000 条摘要，可手工导出当前筛选结果。导出包含进程名和 GUID，请按实验数据管理。

内置 Sigma 规则校验后用 pySigma SQLite 后端编译。204 条中 148 条适配当前 Sysmon 事件映射，其他来源不加载。不读取自定义 SQL 包用于实时监控。按单事件匹配，非跨事件时序检测。命中数是事件与规则配对数量，非恶意文件数。缺字段、规则查询错误及未配置的 Sysmon 事件会影响覆盖率。不会主动执行、拦截或删除程序。文件扫描与日志告警独立，不能直接相加。

离线复核：python sigma_compile.py pack.json，再用 python sigma_sysmon.py pack.json events.xml。仅使用自行编译的可信规则包及 Sysmon XML（Events 根节点），不直接读 EVTX。离线摘要不包含原始事件。测试时用无害事件，避免导出命令行或凭据。

### 实验看板
完成环境配置后，双击 Dashboard.cmd 或运行 python main.py --dashboard。教材结果为 2f24cd4 扫描引擎的固定复测快照，不是本机实时统计。可从历史页面导出 files.csv，再从看板导入，并关联单台主机上授权导出的 Sysmon XML。双击启动程序不会启动任何样本。
动态口径：以进程创建事件的 SHA256 对应静态文件，按 ProcessGuid 或 SourceProcessGuid 关联同进程事件。没有匹配日志或没有适用规则均不进入动态分母。该口径不覆盖 DLL 加载、非独立进程文档、子进程及缺失哈希的事件。看板不推算静动态总命中率；点击导出可保存关联结果。
