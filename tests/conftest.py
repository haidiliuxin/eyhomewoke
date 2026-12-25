"""pytest 配置：测试使用离屏 Qt，不弹真实窗口。"""
from __future__ import annotations

import os
import re
import shutil
import sys
import uuid
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("PYTEST_QT_API", "pyside6")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture
def tmp_path(request):
    """项目内临时目录。

    不使用 pytest 默认的 0o700 临时目录：在部分 Windows 沙箱下，
    0o700 目录会拒绝子进程继续创建子目录。这里用默认权限在项目内建目录，
    普通开发机上同样可用。
    """
    base = ROOT / ".test_tmp"
    base.mkdir(exist_ok=True)
    safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", request.node.name)[:60]
    path = base / f"{safe}-{uuid.uuid4().hex[:8]}"
    path.mkdir(parents=True)
    yield path
    shutil.rmtree(path, ignore_errors=True)

