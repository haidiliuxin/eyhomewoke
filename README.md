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
| `public_only` | 公开 YARA | 471 |
| `custom_only` | 课程 YARA | 19 |
| `public_and_custom` | 公开和课程 YARA | 490 |
| `with_imports` | 公开、课程和已启用的本地导入 YARA | 490 |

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
