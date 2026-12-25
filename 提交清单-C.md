# C｜提交清单

按《项目推进手册》，C 的交付物是 **`ui/`、桌面窗口及操作流程、图文用户手册**。
如果只在小组内交付 C 的部分，把下面“要提交”的内容交给 A 合入即可；最终由 A 打包统一提交。

## 要提交（C 的核心交付）

| 路径 | 说明 |
|---|---|
| `ui/`（14 个 .py） | 桌面界面源码：四个页面、主窗口、契约、样式、`real_backend.py` 真实适配层、Mock 服务 |
| `ui_demo.py`、`run_demo.bat` | 用 Mock 服务独立运行界面演示的入口（不是最终 main.py） |
| `用户手册.md` | 图文用户手册 |
| `docs/screenshots/`（11 张 PNG） | 用户手册截图 |
| `requirements.txt`、`requirements-dev.txt` | 依赖：PySide6 6.12.1；pytest 9.2.0、pytest-qt 4.5.0 |

## 建议一起提交（接口、测试、交接材料）

| 路径 | 说明 |
|---|---|
| `接口清单-C.md` | C 调用/对外提供的接口与参数含义 |
| `界面功能与接口映射.md` | 每个界面功能对应哪个接口 |
| `ABD接口对齐-C.md` | 按 A/B/D 实际接口文档对齐：真实接口、字段/状态映射、仍待联调假设 |
| `默认约定-C.md` | 原默认项与实际文档的对照、适配层仍采用的假设 |
| `实现说明-C.md` | 代码结构、真实 A/B/D 的接入方法、测试记录 |
| `环境说明.md`、`README.md` | 环境与总览 |
| `tests/`（9 个 .py，53 个用例） | pytest + pytest-qt 自动化测试（含真实适配层映射测试） |
| `tools/check_env.py`、`tools/capture_manual.py` | 环境检查、重生成手册截图 |
| `pytest.ini`、`.gitignore` | 测试与忽略配置 |
| `demo_files/`（6 个文件） | 无害演示文本（普通 UTF-8 文本，非样本） |
| `examples/`（3 个文件） | 示例规则导入文件（无害文本） |
| `A模块README.md`、`B模块接口文档.md`、`C模块接口README.md` | 收到的 A/B/D 接口原文档（C 的 README 实为 D 的接入说明） |
| `项目推进手册.md` | 可选：原分工手册，不必随代码提交 |

## 不要提交

| 不要提交 | 原因 |
|---|---|
| `大作业/.venv/`（约 684 MB） | 本地虚拟环境，体积大；对方用 `requirements.txt` 重建即可 |
| `__pycache__/`、`*.pyc` | Python 缓存，已忽略（提交前已清理） |
| `.pytest_cache/`、`.tmp/`、`.test_tmp/` | 测试/临时缓存，已忽略 |
| 工作区根目录的 `samples/`、`analysis/`、`logs/`、`实验*` 等 | 前序实验文件，**含原始恶意样本**，**不是 C 的交付物，绝不能打进附件** |

## 提交前核对

- 提交范围只在 `大作业/` 内；不要把整个 `恶意代码/` 工作区打包。
- 最终统一测试前，由 A 的 `main.py` 注入真实 A/B/D 服务；`ui/mocks.py`、`ui_demo.py` 只用于开发演示，不应成为最终软件的依赖入口。
- 真实运行需要：Python 3.14.6，`requirements.txt` 中的 PySide6==6.12.1；重装环境见 `环境说明.md`。
- 53 个测试：`cd 大作业 && .venv\Scripts\python.exe -m pytest tests --tb=short` → `53 passed`。
- 最终附件不得含原始恶意样本；本清单中的 `demo_files/`、`examples/` 都是无害普通文本。
