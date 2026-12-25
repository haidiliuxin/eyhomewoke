"""界面显示用的小工具：只做格式化/状态文案，不计算任何检测或统计指标。"""
from __future__ import annotations

from datetime import datetime
from math import isfinite
from typing import Any

from .contracts import ScanStatus, Verdict


def enum_text(value: Any, default: str = "—") -> str:
    """枚举/字符串转中文文本。"""
    if value is None:
        return default
    v = getattr(value, "value", value)
    text = str(v).strip()
    return text if text else default


def is_completed(status: Any) -> bool:
    return enum_text(status, "") == ScanStatus.COMPLETED.value


def display_verdict(status: Any, verdict: Any) -> str:
    """只有“完成”才显示判定；未完成一律显示“—”，永不显示“安全”。"""
    if not is_completed(status) or verdict is None:
        return "—"
    return enum_text(verdict)


def display_rule_ids(rule_ids: Any) -> str:
    if not rule_ids:
        return "—"
    return ", ".join(str(x) for x in rule_ids)


def format_ratio(value: Any, none_text: str = "—") -> str:
    """把 0.0–1.0 的比率格式化为百分比；None → “—”（D 文档的口径）。"""
    if value is None:
        return none_text
    try:
        f = float(value)
    except (TypeError, ValueError):
        return none_text
    if not isfinite(f):
        return none_text
    return f"{f * 100:.1f}%"


def format_duration(ms: Any, none_text: str = "—") -> str:
    """毫秒耗时格式化；None → “—”。"""
    if ms is None:
        return none_text
    try:
        f = float(ms)
    except (TypeError, ValueError):
        return none_text
    if not isfinite(f):
        return none_text
    if abs(f) >= 1000:
        return f"{f / 1000:.1f} 秒"
    return f"{f:.0f} 毫秒"


def format_datetime(value: Any) -> str:
    """ISO 8601 时间字符串 → 2026-12-24 15:20。**只做显示转换。**"""
    if not value:
        return "—"
    text = str(value)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text.replace("T", " ")[:16]


def status_tone(status: Any) -> str:
    """状态 → 样式 tone。"""
    text = enum_text(status, "")
    if text == ScanStatus.COMPLETED.value:
        return "success"
    if text == ScanStatus.FAILED.value:
        return "danger"
    if text == ScanStatus.TIMEOUT.value:
        return "warning"
    if text == ScanStatus.CANCELLED.value:
        return "muted"
    if text == ScanStatus.RUNNING.value:
        return "info"
    return "muted"


def verdict_tone(verdict: Any) -> str:
    text = enum_text(verdict, "")
    if text == Verdict.HIT.value:
        return "danger"
    if text == Verdict.MISS.value:
        return "muted"
    return "muted"


def shorten(text: str, limit: int = 80) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    keep = max(1, (limit - 1) // 2)
    return text[:keep] + "…" + text[-keep:]
