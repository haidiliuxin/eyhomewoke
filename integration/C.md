# 大作业｜C 桌面界面

本目录是 C（桌面界面与用户操作）的交付物，基于 PySide6 实现；接口已按 2026-12-25 收到的 A/B/D 实际接口文档对齐。
总览见 [实现说明-C.md](实现说明-C.md)，接口对齐差异见 [ABD接口对齐-C.md](ABD接口对齐-C.md)。

## 快速开始

```bat
cd 大作业
.venv\Scripts\python.exe ui_demo.py
```

- `ui_demo.py` 使用 Mock 服务，可完整演示四个页面（对齐后的界面流程）。
- 最终软件由 A 的 `main.py` 注入真实 A/B/D 服务后调用 `ui.app.run_ui(...)`；真实适配入口在 `ui/real_backend.py`（`build_real_services` 一行工厂）。

## 测试

```bat
.venv\Scripts\python.exe -m pytest tests --tb=short
```

当前 **53 个用例**全部通过（离屏 Qt，不弹窗），其中 `tests/test_real_backend.py` 是在符合接口文档形状的假模块上测真实适配层。

## 文档

| 文档 | 内容 |
|---|---|
| [用户手册.md](用户手册.md) | 图文操作手册（11 张截图，位于 `docs/screenshots/`） |
| [ABD接口对齐-C.md](ABD接口对齐-C.md) | 按 A/B/D 实际文档对齐：调用的真实接口、字段/状态映射、仍待联调假设 |
| [接口清单-C.md](接口清单-C.md) | C 调用的 A/B/D 实际接口 + C 的 UI 适配接口 + C 对外入口，参数含义与实现功能 |
| [界面功能与接口映射.md](界面功能与接口映射.md) | 每个页面功能对应哪个真实接口/适配接口 |
| [默认约定-C.md](默认约定-C.md) | 原默认项与实际文档的对照、适配层仍采用的假设 |
| [实现说明-C.md](实现说明-C.md) | 代码结构、运行、接入 A/B/D、测试记录与未完成项 |
| [环境说明.md](环境说明.md) | Python 3.14.6 / PySide6 6.12.1 环境说明 |
| [提交清单-C.md](提交清单-C.md) | 要/不要提交哪些文件 |
| A模块README.md、B模块接口文档.md、C模块接口README.md | 收到的 A/B/D 接口原文档（C 接口 README 实为 D 的接入说明） |
| [项目推进手册.md](项目推进手册.md) | 原项目分工手册 |

## 主要文件

- `ui/`：桌面界面代码（`contracts.py` 契约、`real_backend.py` 真实 A/B/D 适配层、`mocks.py` 演示 Mock）
- `ui_demo.py`：Mock 演示入口（不是最终 main.py）
- `tests/`：pytest + pytest-qt 测试（53 个）
- `tools/capture_manual.py`：重新生成用户手册截图
- `docs/screenshots/`：用户手册截图
- `demo_files/`、`examples/`：无害的演示文本与示例规则

> 截图与演示数据来自 Mock 服务，不代表真实检测能力；统一测试前用 A/B/D 的真实实现替换 `ui_demo.py` 中的注入服务。
