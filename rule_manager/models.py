"""B 与 C 的数据契约。"""
from dataclasses import dataclass
from pathlib import Path


class RuleError(ValueError):
    """可向界面展示的规则库错误。"""


@dataclass(frozen=True)
class RuleInfo:
    rule_id: str
    name: str
    category: str
    source: str
    enabled: bool
    package_version: str | None
    compile_errors: tuple[str, ...]
    kind: str
    origin: str
    group_ids: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class RulePackageInfo:
    version: str
    rule_ids: tuple[str, ...]
    profile: str
    path: Path | None


@dataclass(frozen=True)
class CompileError:
    rule_id: str | None
    message: str


@dataclass(frozen=True)
class RuleImportResult:
    added_rule_ids: tuple[str, ...] = ()
    duplicate_rule_ids: tuple[str, ...] = ()
    compile_errors: tuple[CompileError, ...] = ()
