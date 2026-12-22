# B 模块使用说明

本模块维护检测规则，并把已启用的 YARA 原文打包。桌面程序从源码仓库根目录运行。需要可写的状态目录和 Python 3.10 以上版本，建议使用 3.13。3.10 只执行 Sigma 基础校验，3.11 起还会调用 pySigma。

## 首次运行

在仓库根目录用 PowerShell 执行以下命令。已有虚拟环境时可直接使用其中的 Python。

```powershell
python -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install -r requirements-b.txt
& $python -m unittest -v
& $python -m rule_manager public_only
& $python -m rule_manager public_and_custom
```

最后两条命令分别打印可加载的绝对目录。每次成功发布都会切换当前版本。首次发布前和当前配置无启用规则时，界面应提示“暂无可用规则包”。不要把 `rules/` 或整个 `.rule-data/` 传给扫描器，A 会递归读取禁用规则或历史版本。

| 配置 | 参加扫描的来源 | 初始规则数 |
|---|---|---:|
| `public_only` | 公开库 | 471 |
| `public_and_custom` | 公开库和课程规则 | 490 |
| `custom_only` | 课程规则 | 19 |
| `with_imports` | 公开库、课程规则及本地已启用的 YARA | 490 |

## A 的加载流程

更新规则库后需重新发布一次。每批固定请求版本，在启动 Scanner 之前完成校验。以下示例接收 C 提交的版本、无害目标以及 D 的回调。

```python
from engine import Scanner
from rule_manager import RuleService, RuleError

service = RuleService()

def scan_batch(target, requested_version, save_batch, save_row):
    try:
        pack = service.load_verified_pack(requested_version)
    except (RuleError, OSError) as exc:
        raise RuntimeError(f"未启动扫描，{exc}") from exc
    job = Scanner(pack.rules)
    save_batch(job.run_id, pack.info, pack.manifest)
    return job.run(target, lambda row: save_row(pack.annotate_result(row)))
```

C 和 D 应使用增强后的 rule_hits 展示与导出每条命中的作者、来源和稳定 ID。signature-base 的命中消息必须保留作者。禁止在校验失败后退回旧入口。A 原有 load_rules(path) 和 main.py 仍可独立运行，但它们不会核对清单，也不会输出该署名。正式扫描应使用以上适配流程，不要先验包再调用路径加载。

若提示缺失、额外文件或摘要不符，停止使用该版本，保留错误记录，隔离损坏目录并在可信资源上重新生成。也可使用全新的独立状态目录重发，注意同步原开关和配置。已损坏的历史批次不能单凭旧命名空间重新归因。

## 桌面版打包清单

1. 保留 A 的 engine/、main.py 入口，加入 rule_manager/ 全部 Python 文件。按 requirements-b.txt 安装依赖，它引用 requirements.txt。随目标平台打包 yara-python 本地扩展、PyYAML、Python 3.11 及以上的 pySigma 和相应传递依赖。建议使用 Python 3.13.5。
2. 将 rules/ 整体作为资源，与 rule_manager/ 同级。保持 public、custom、sigma、metadata 和 licenses 目录及原始字节，禁止转码或转换行尾。连同第三方许可说明一起交付。开发仓库内的 pyproject.toml 仍只安装 A。
3. 在可写项目默认使用 .rule-data。只读安装目录可由 A 指定可信的用户应用数据子目录，例如 Windows 下 Path(os.environ["LOCALAPPDATA"]) / "eyhomewoke" / "rules"。将该路径作为 RuleService(state_dir=...) 的入参，所有服务实例保持一致。CLI 可用 python -m rule_manager public_and_custom --state-dir 目录。不要把未审核的导入路径作为状态根目录。
4. 安装后先生成并验证配置，使用临时文本做冒烟测试。不要随安装包分发本地状态、导入文件或历史版本。发布和验包都依赖当前可信索引，更新资源时需重发，D 另存历史清单。

## 日常维护

- 在规则页用类型、来源和分类筛选。Sigma 为日志规则，仅展示。两条 PDF 规则及一条 PowerShell 编码片段规则初始停用。
- 每次导入一个 UTF-8 规则文件，最长 1 MiB。新规则先停用，审查来源、使用许可和匹配范围后再启用。导入的 YARA 只在 `with_imports` 中生效。
- 同文件规则联动，操作前展示 `group_ids`。启停成功后自动重建当前配置。对比实验前确认 `profile` 和 `version`。
- `.rule-data/state.json` 保存本地规则、状态和当前版本指针。每个版本子目录包含 `manifest.json`、YARA 和适用的许可文件。该目录由程序管理，不随 Git 提交。历史版本供 D 查证，清理前应确认对应批次已归档。
- A 当前的 `pyproject.toml` 只打包引擎。整合桌面版时需随附 `rule_manager/`、`rules/`、依赖和许可文件，并提供可写的状态目录。

[接口文档](B模块接口文档.md) · [许可说明](第三方许可说明.md)
